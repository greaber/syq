//! Shows a rerun whether a part of a file is still what an earlier run copied.
//!
//! Every byte of a large copy goes through this. A GMAC takes about a third of
//! the processor time that BLAKE3 takes. Only the private recovery record holds
//! its key, so nobody else can tell which other contents would pass.
use crate::hashing::{Digest, HashAlgorithm, Hasher};
use anyhow::Context;
use aws_lc_rs::aead::{Aad, LessSafeKey, Nonce, UnboundKey, AES_128_GCM};
use serde::{Deserialize, Serialize};

/// The key of one record.
#[derive(Clone, Copy, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub(crate) struct Key([u8; 16]);
impl Key {
    /// None where it would not be used.
    pub fn random() -> Option<Self> {
        let number = fast().then(random).flatten()?;
        Some(Self(number.to_be_bytes()))
    }
    #[cfg(test)]
    pub fn of(byte: u8) -> Self {
        Self([byte; 16])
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

fn random() -> Option<u128> {
    let mut bytes = [0; 16];
    getrandom::fill(&mut bytes).ok()?;
    Some(u128::from_be_bytes(bytes))
}

/// Whether the processor has instructions for a GMAC. BLAKE3 takes less time
/// without them.
fn fast() -> bool {
    #[cfg(target_arch = "x86_64")]
    return std::arch::is_x86_feature_detected!("pclmulqdq");
    #[cfg(target_arch = "aarch64")]
    return std::arch::is_aarch64_feature_detected!("pmull");
    #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
    false
}

/// How the parts of a record are checked.
#[derive(Clone, Copy)]
pub(crate) struct PartCheck {
    key: Option<Key>,
    hash: HashAlgorithm,
}
/// A plain hash.
impl From<HashAlgorithm> for PartCheck {
    fn from(hash: HashAlgorithm) -> Self {
        Self { key: None, hash }
    }
}
impl PartCheck {
    /// A record has no key if 0.12 began it, or a processor for which `hash`
    /// takes less time.
    pub fn new(key: Option<Key>, hash: HashAlgorithm) -> Self {
        Self { key, hash }
    }
    /// The sum of a part that is copied now.
    pub fn sum(self) -> PartSum {
        // Each sum has a nonce of its own, also when a part is copied again.
        let number = self.key.filter(|_| fast()).and_then(|_| random());
        self.with(number.map(|number| number >> 32))
    }
    /// The same kind of sum as `recorded`, only to compare a part with it. That
    /// takes the same nonce, as when a message is opened.
    pub fn again(self, recorded: &str) -> PartSum {
        self.with(Keyed::nonce(recorded))
    }
    /// Whether this would check a part by the sum that `other` recorded for it
    /// in the same way.
    pub fn keeps(self, recorded: &str, other: Self) -> bool {
        Keyed::nonce(recorded).is_some() || self.hash == other.hash
    }
    fn with(self, nonce: Option<u128>) -> PartSum {
        match self.key.zip(nonce) {
            Some((key, nonce)) => PartSum::Keyed(Box::new(Keyed::new(key, nonce))),
            None => PartSum::Hash(self.hash, self.hash.hasher()),
        }
    }
}

/// The sum of one part, of which the bytes come in order.
pub(crate) enum PartSum {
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

/// Makes a tag of each piece of a part, and a hash of all tags.
pub(crate) struct Keyed {
    key: LessSafeKey,
    /// The random nonce of the first piece, of 96 bits. Each piece has the next
    /// one, which is one of the ways in NIST SP 800-38D.
    nonce: u128,
    tagged: u128,
    /// The beginning of the next piece.
    piece: Vec<u8>,
    tags: blake3::Hasher,
}
impl Keyed {
    /// A tag is made of a whole piece at once. Most of what a network brings at
    /// a time is longer, and only its ends have to be collected.
    const PIECE: usize = 16 << 10;
    const NAME: &str = "gmac";

    fn new(Key(key): Key, nonce: u128) -> Self {
        let key = UnboundKey::new(&AES_128_GCM, &key).expect("a key of 16 bytes");
        Self {
            key: LessSafeKey::new(key),
            nonce,
            tagged: 0,
            piece: Vec::new(),
            tags: blake3::Hasher::new(),
        }
    }
    /// The nonce of a sum that this made.
    fn nonce(sum: &str) -> Option<u128> {
        let mut fields = sum.split('-');
        let ours = fields.next() == Some(Self::NAME);
        let nonce = u128::from_str_radix(fields.next()?, 16).ok();
        nonce.filter(|nonce| ours && nonce >> 96 == 0)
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
        let mut nonce = [0; 12];
        nonce.copy_from_slice(&(self.nonce + self.tagged).to_be_bytes()[4..]);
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
        let tags = self.tags.finalize();
        format!("{}-{:024x}-{tags}", Self::NAME, self.nonce)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const PIECE: usize = Keyed::PIECE;
    const KEY: &str = "000102030405060708090a0b0c0d0e0f";
    fn keyed(key: &str) -> PartCheck {
        let key = serde_json::from_value(key.into()).unwrap();
        PartCheck::new(Some(key), HashAlgorithm::Blake3)
    }
    /// With this nonce, or none.
    fn sum(check: PartCheck, nonce: &str, pieces: &[&[u8]]) -> String {
        let mut sum = check.again(&format!("gmac-{nonce}-"));
        pieces.iter().for_each(|piece| sum.update(piece));
        sum.finish()
    }
    fn data(length: usize) -> Vec<u8> {
        (0..length).map(|i| (i % 251) as u8).collect()
    }

    #[test]
    fn a_sum_does_not_depend_on_how_the_bytes_come() {
        let check = keyed(KEY);
        for length in [0, 1, PIECE - 1, PIECE, PIECE + 1, 3 * PIECE + 5] {
            let data = data(length);
            let whole = sum(check, "7", &[&data]);
            for step in [1000, PIECE - 1, PIECE, PIECE + 1, 2 * PIECE + 3] {
                let steps: Vec<_> = data.chunks(step).collect();
                assert_eq!(
                    sum(check, "7", &steps),
                    whole,
                    "{length} in steps of {step}"
                );
            }
        }
    }

    #[test]
    fn a_sum_shows_every_change() {
        let (check, data) = (keyed(KEY), data(2 * PIECE + 5));
        let mut seen = std::collections::HashSet::new();
        // The nonce alone does not count as a difference.
        let mut new = |sum: String| seen.insert(sum.rsplit('-').next().unwrap().to_owned());
        assert!(new(sum(check, "1", &[&data])));
        for at in [0, 15, 16, PIECE - 1, PIECE, 2 * PIECE, 2 * PIECE + 4] {
            let mut changed = data.clone();
            changed[at] ^= 1;
            assert!(new(sum(check, "1", &[&changed])), "byte {at}");
        }
        assert!(new(sum(check, "1", &[&data[1..]])));
        assert!(new(sum(check, "1", &[&data[..data.len() - 1]])));
        assert!(new(sum(check, "1", &[&data, &[0]])));
        // Two pieces that changed places, another nonce, and another key.
        let (first, rest) = data.split_at(PIECE);
        let (second, rest) = rest.split_at(PIECE);
        assert!(new(sum(check, "1", &[second, first, rest])));
        assert!(new(sum(check, "2", &[&data])));
        let other = keyed("100102030405060708090a0b0c0d0e0f");
        assert!(new(sum(other, "1", &[&data])));
        assert!(new(sum(HashAlgorithm::Blake3.into(), "1", &[&data])));
    }

    #[test]
    fn a_part_is_compared_with_the_kind_of_sum_it_has() {
        let data = data(PIECE + 5);
        let whole = |mut sum: PartSum| {
            sum.update(&data);
            sum.finish()
        };
        let (check, plain) = (keyed(KEY), PartCheck::from(HashAlgorithm::Blake3));
        let (first, second) = (whole(check.sum()), whole(check.sum()));
        if fast() {
            assert_ne!(first, second, "each has a nonce of its own");
        }
        for recorded in [first, second, whole(plain.sum())] {
            assert_eq!(whole(check.again(&recorded)), recorded);
        }
        // The next nonce after the last one is the first.
        let last = format!("{:x}", (1u128 << 96) - 1);
        let recorded = sum(check, &last, &[&data]);
        assert_eq!(whole(check.again(&recorded)), recorded);
        assert_ne!(recorded, sum(check, "0", &[&data]));
        // Without the key, nothing passes.
        let recorded = sum(check, "1", &[&data]);
        assert_ne!(whole(plain.again(&recorded)), recorded);
    }

    /// Records outlive the version that wrote them.
    #[test]
    fn sums_and_keys_keep_their_form() {
        let data = data(PIECE + 5);
        assert_eq!(sum(keyed(KEY), "0123456789abcdef01234567", &[&data]),
            "gmac-0123456789abcdef01234567-9244167657b96e10eaa515f6bd75ad66a239210ce4c3abad4c8b335834598395");
        let key: Key = serde_json::from_value(KEY.into()).unwrap();
        assert_eq!(serde_json::to_value(key).unwrap(), KEY);
        for text in ["", "00", "+00102030405060708090a0b0c0d0e0f", &KEY[1..]] {
            let key: Result<Key, _> = serde_json::from_value(text.into());
            assert!(key.is_err(), "{text}");
        }
        let hash = sum(HashAlgorithm::Blake3.into(), "1", &[&data]);
        assert_eq!(hash, blake3::hash(&data).to_hex().as_str());
    }
}
