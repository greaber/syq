//! Shows a rerun whether a part of a file is still what an earlier run copied.
//!
//! Every byte of a large copy goes through this. A GMAC takes a third of the
//! processor time that BLAKE3 takes. It protects as well, since only the
//! private recovery record holds its key and the sums: nobody else can tell
//! which other contents would pass.
use crate::hashing::{Digest, HashAlgorithm, Hasher};
use anyhow::Context;
use aws_lc_rs::aead::{Aad, LessSafeKey, Nonce, UnboundKey, AES_128_GCM};
use serde::{Deserialize, Serialize};

/// The key of one record.
#[derive(Clone, Copy, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub(super) struct Key([u8; 16]);
impl Key {
    /// None on processors without the instructions for a GMAC, where BLAKE3
    /// takes less time.
    pub fn random() -> anyhow::Result<Option<Self>> {
        #[cfg(target_arch = "x86_64")]
        let fast = std::arch::is_x86_feature_detected!("pclmulqdq");
        #[cfg(target_arch = "aarch64")]
        let fast = std::arch::is_aarch64_feature_detected!("pmull");
        #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
        let fast = false;
        let mut key = [0; 16];
        getrandom::fill(&mut key)?;
        Ok(fast.then_some(Self(key)))
    }
}
impl From<Key> for String {
    fn from(key: Key) -> Self {
        key.0.iter().map(|byte| format!("{byte:02x}")).collect()
    }
}
impl TryFrom<String> for Key {
    type Error = anyhow::Error;
    fn try_from(text: String) -> anyhow::Result<Self> {
        let digits = text.len() == 32 && text.bytes().all(|digit| digit.is_ascii_hexdigit());
        let key = u128::from_str_radix(&text, 16).ok().filter(|_| digits);
        Ok(Self(key.context("invalid key")?.to_be_bytes()))
    }
}

/// How the parts of a record are checked.
#[derive(Clone, Copy)]
pub(super) enum PartCheck {
    Key(Key),
    /// Of records without a key, as earlier versions wrote them.
    Hash(HashAlgorithm),
}
impl From<HashAlgorithm> for PartCheck {
    fn from(algorithm: HashAlgorithm) -> Self {
        Self::Hash(algorithm)
    }
}
impl PartCheck {
    pub fn sum(self, part: u64) -> PartSum {
        match self {
            Self::Key(key) => PartSum::Keyed(Box::new(Keyed::new(key, part))),
            Self::Hash(algorithm) => PartSum::Hash(algorithm, algorithm.hasher()),
        }
    }
}

/// The sum of one part, of which the bytes come in order.
pub(super) enum PartSum {
    Keyed(Box<Keyed>),
    Hash(HashAlgorithm, Hasher),
}
impl PartSum {
    pub fn update(&mut self, bytes: &[u8]) {
        match self {
            Self::Keyed(keyed) => keyed.update(bytes),
            Self::Hash(_, hasher) => hasher.update(bytes),
        }
    }
    pub fn finish(self) -> String {
        match self {
            Self::Keyed(keyed) => keyed.finish(),
            Self::Hash(algorithm, hasher) => Digest::from_hash(algorithm, &hasher.finalize()).value,
        }
    }
}

/// The hash of the tags of all pieces of a part.
pub(super) struct Keyed {
    key: LessSafeKey,
    part: u64,
    tagged: u32,
    /// The beginning of the next piece.
    piece: Vec<u8>,
    tags: blake3::Hasher,
}
impl Keyed {
    /// A tag is made of a whole piece at once. More than this would not fit in
    /// the cache next to the processor.
    const PIECE: usize = 64 << 10;

    fn new(Key(key): Key, part: u64) -> Self {
        let key = UnboundKey::new(&AES_128_GCM, &key).expect("a key of 16 bytes");
        Self {
            key: LessSafeKey::new(key),
            part,
            tagged: 0,
            piece: Vec::new(),
            tags: blake3::Hasher::new(),
        }
    }
    fn update(&mut self, mut bytes: &[u8]) {
        while !bytes.is_empty() {
            let missing = Self::PIECE - self.piece.len();
            if bytes.len() < missing {
                self.piece.reserve_exact(missing);
                self.piece.extend_from_slice(bytes);
                return;
            }
            let (end, rest) = bytes.split_at(missing);
            if self.piece.is_empty() {
                self.tag(end);
            } else {
                let mut piece = std::mem::take(&mut self.piece);
                piece.extend_from_slice(end);
                self.tag(&piece);
                piece.clear();
                self.piece = piece;
            }
            bytes = rest;
        }
    }
    fn tag(&mut self, piece: &[u8]) {
        // No two pieces of a file have the same. A piece that is copied again
        // does, but nobody sees either tag.
        let mut nonce = [0; 12];
        nonce[..8].copy_from_slice(&self.part.to_le_bytes());
        nonce[8..].copy_from_slice(&self.tagged.to_le_bytes());
        self.tagged += 1;
        let nonce = Nonce::assume_unique_for_key(nonce);
        let tag = self
            .key
            .seal_in_place_separate_tag(nonce, Aad::from(piece), &mut []);
        self.tags.update(tag.expect("a short piece").as_ref());
    }
    fn finish(mut self) -> String {
        let piece = std::mem::take(&mut self.piece);
        if !piece.is_empty() {
            self.tag(&piece);
        }
        self.tags.finalize().to_hex().to_string()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const KEY: &str = "000102030405060708090a0b0c0d0e0f";
    fn keyed(key: &str) -> PartCheck {
        PartCheck::Key(serde_json::from_value(key.into()).unwrap())
    }
    fn sum(check: PartCheck, part: u64, pieces: &[&[u8]]) -> String {
        let mut sum = check.sum(part);
        pieces.iter().for_each(|piece| sum.update(piece));
        sum.finish()
    }
    fn data(length: usize) -> Vec<u8> {
        (0..length).map(|i| (i % 251) as u8).collect()
    }

    #[test]
    fn a_sum_does_not_depend_on_how_the_bytes_come() {
        const PIECE: usize = Keyed::PIECE;
        let check = keyed(KEY);
        for length in [0, 1, PIECE - 1, PIECE, PIECE + 1, 3 * PIECE + 5] {
            let data = data(length);
            let whole = sum(check, 7, &[&data]);
            for step in [1000, PIECE - 1, PIECE, PIECE + 1, 2 * PIECE + 3] {
                let steps: Vec<_> = data.chunks(step).collect();
                assert_eq!(sum(check, 7, &steps), whole, "{length} in steps of {step}");
            }
        }
    }

    #[test]
    fn a_sum_shows_every_change() {
        const PIECE: usize = Keyed::PIECE;
        let (check, data) = (keyed(KEY), data(2 * PIECE + 5));
        let mut seen = std::collections::HashSet::new();
        assert!(seen.insert(sum(check, 1, &[&data])));
        for at in [0, 15, 16, PIECE - 1, PIECE, 2 * PIECE, 2 * PIECE + 4] {
            let mut changed = data.clone();
            changed[at] ^= 1;
            assert!(seen.insert(sum(check, 1, &[&changed])), "byte {at}");
        }
        assert!(seen.insert(sum(check, 1, &[&data[1..]])));
        assert!(seen.insert(sum(check, 1, &[&data[..data.len() - 1]])));
        assert!(seen.insert(sum(check, 1, &[&data, &[0]])));
        // Two pieces that changed places, another part, and another key.
        let (first, rest) = data.split_at(PIECE);
        let (second, rest) = rest.split_at(PIECE);
        assert!(seen.insert(sum(check, 1, &[second, first, rest])));
        assert!(seen.insert(sum(check, 2, &[&data])));
        let other = keyed("100102030405060708090a0b0c0d0e0f");
        assert!(seen.insert(sum(other, 1, &[&data])));
        assert!(seen.insert(sum(HashAlgorithm::Blake3.into(), 1, &[&data])));
    }

    /// Records outlive the version that wrote them.
    #[test]
    fn sums_and_keys_keep_their_form() {
        let data = data(Keyed::PIECE + 5);
        assert_eq!(
            sum(keyed(KEY), 3, &[&data]),
            "6c750c1f220f02bcb15763a579cf27257ebf796025e9d57b6fdb621f808e7e52"
        );
        let key: Key = serde_json::from_value(KEY.into()).unwrap();
        assert_eq!(serde_json::to_value(key).unwrap(), KEY);
        for text in ["", "00", "+00102030405060708090a0b0c0d0e0f", &KEY[1..]] {
            let key: Result<Key, _> = serde_json::from_value(text.into());
            assert!(key.is_err(), "{text}");
        }
        let hash = sum(HashAlgorithm::Blake3.into(), 3, &[&data]);
        assert_eq!(hash, blake3::hash(&data).to_hex().as_str());
    }
}
