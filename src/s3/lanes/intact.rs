//! Whether contents are those that the service has a checksum of.
use super::http1::headers;
use crate::s3::surprises::confirmed_other_contents;
use aws_smithy_checksums::ChecksumAlgorithm::{self, Crc32, Crc32c, Crc64Nvme, Sha1, Sha256};
use base64::Engine as _;
use bytes::Bytes;
use std::sync::atomic::{AtomicU32, AtomicU8, Ordering::Relaxed};

/// In the order in which the SDK prefers them.
const CHECKSUMS: [(&str, ChecksumAlgorithm); 5] = [
    ("x-amz-checksum-crc64nvme", Crc64Nvme),
    ("x-amz-checksum-crc32c", Crc32c),
    ("x-amz-checksum-crc32", Crc32),
    ("x-amz-checksum-sha1", Sha1),
    ("x-amz-checksum-sha256", Sha256),
];

/// The checksum that the service sent in `head`, if it sent one of [`CHECKSUMS`], and which one it
/// is. As with the SDK, only the first one that it knows counts, and one of an object's parts tells
/// nothing. Google sends its own in another header.
fn told(head: &[u8]) -> Option<(usize, Vec<u8>)> {
    const START: &[u8] = b"x-amz-checksum-";
    const GOOGLE: &[u8] = b"x-goog-hash";
    let checksums = headers(head).filter_map(|(name, value)| {
        if name.eq_ignore_ascii_case(GOOGLE) {
            let mut sums = value.split(|byte| *byte == b',').map(<[u8]>::trim_ascii);
            let sum = sums.find_map(|sum| sum.strip_prefix(b"crc32c="))?;
            return Some((CRC32C, sum));
        }
        let may_be = name.len() > START.len() && name[..START.len()].eq_ignore_ascii_case(START);
        let is = |(known, _): &(&str, _)| name.eq_ignore_ascii_case(known.as_bytes());
        let rank = may_be.then(|| CHECKSUMS.iter().position(is))??;
        Some((rank, value))
    });
    let (rank, value) = checksums.min_by_key(|(rank, _)| *rank)?;
    let engine = base64::engine::general_purpose::STANDARD;
    // That of parts has their number at the end.
    Some((rank, engine.decode(value).ok()?))
}

/// The MD5s of each of these `contents`.
fn hashes(contents: &[&[u8]]) -> Vec<[u8; 16]> {
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    {
        // Together, they take a fraction of the time.
        let mut hashes = vec![[0; 16]; contents.len()];
        md5_many::Md5Many::new().hash_many(contents, &mut hashes);
        hashes
    }
    #[cfg(not(all(target_os = "linux", target_arch = "x86_64")))]
    {
        use md5::Digest as _;
        let hash = |contents: &&[u8]| md5::Md5::digest(contents).into();
        contents.iter().map(hash).collect()
    }
}

/// The MD5 that an ETag seems to be.
fn hash(etag: &[u8]) -> Option<[u8; 16]> {
    let etag = etag.strip_prefix(b"\"").unwrap_or(etag);
    let etag = etag.strip_suffix(b"\"").unwrap_or(etag);
    let mut hash = [0; 16];
    let digit = |digit: u8| char::from(digit).to_digit(16);
    for (byte, digits) in hash.iter_mut().zip(etag.chunks(2)) {
        let &[high, low] = digits else { return None };
        *byte = (digit(high)? * 16 + digit(low)?) as u8;
    }
    (etag.len() == 32).then_some(hash)
}

fn checksum(rank: usize, contents: &[u8]) -> Bytes {
    let mut checksum = CHECKSUMS[rank].1.into_impl();
    checksum.update(contents);
    checksum.finalize()
}

/// Whether `contents` have the checksum that the service sent in `head`, if it sent one.
pub(in crate::s3) fn are_intact(head: &[u8], contents: &[u8]) -> bool {
    told(head).is_none_or(|(rank, sum)| checksum(rank, contents) == sum)
}

/// Checksums of something that is uploaded: those that services tell without being asked.
#[derive(Clone, Copy, Default)]
pub(in crate::s3) struct Sums {
    crc64nvme: [u8; 8],
    crc32c: [u8; 4],
    crc32: [u8; 4],
    md5: Option<[u8; 16]>,
}
impl Sums {
    /// That of one of [`CHECKSUMS`].
    fn of(&self, rank: usize) -> Option<&[u8]> {
        match rank {
            CRC64NVME => Some(&self.crc64nvme),
            CRC32C => Some(&self.crc32c),
            CRC32 => Some(&self.crc32),
            _ => None,
        }
    }
}

/// What the answer to an upload says of what was stored.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(in crate::s3) enum Receipt {
    /// It is what was sent.
    Fits,
    /// Its checksum is that of something else.
    OtherContents,
    /// It has a checksum for which one has to look at the contents again ([`Receipts::compare`]). No
    /// service is known to send one of those without being asked for it.
    AnotherSum,
    /// Its ETag is that of something else, or the service has another kind of ETag for this one.
    OtherEtag,
    /// It does not show which, and nor do the answers to others.
    #[default]
    Silent,
    /// It does not show which, though the answers to others did, by their checksum or their ETag. So
    /// this is about something else, or the service does not treat all objects the same.
    Unclear,
}

/// Whether the answers to uploads are about what was sent.
///
/// Only their order tells which request an answer is for, as HTTP/1.1 has it. Nothing else would
/// show that a service does not keep to that. But most of them send a checksum of what they have
/// stored, or an ETag that is one. This also shows that nothing has happened to it on its way.
pub(in crate::s3) struct Receipts {
    may_repeat: bool,
    /// What the answer to each upload shows by: its checksum, its ETag or nothing. Zero until that
    /// is known.
    by: AtomicU8,
    /// So many answers left that open.
    without: AtomicU32,
}
const NOTHING: u8 = 1;
const ETAG: u8 = 2;
const SUM: u8 = 3;
const CRC64NVME: usize = 0;
const CRC32C: usize = 1;
const CRC32: usize = 2;
/// After so many answers, it is not expected to show any more, unless one comes with a checksum.
const SOME: u32 = 64;

impl Receipts {
    /// What is unclear is stored again. Unless it may be, only the checksum of something else
    /// counts.
    pub fn new(may_repeat: bool) -> Self {
        Self {
            may_repeat,
            by: if may_repeat { 0 } else { NOTHING }.into(),
            without: AtomicU32::new(0),
        }
    }

    pub fn may_repeat(&self) -> bool {
        self.may_repeat
    }

    /// The checksums of each of these `contents`.
    pub fn sums(&self, contents: &[&[u8]]) -> Vec<Sums> {
        let mut md5 = match self.by.load(Relaxed) {
            0 | ETAG => hashes(contents),
            _ => Vec::new(),
        }
        .into_iter();
        let sums = contents.iter().map(|contents| {
            // These take next to no time.
            let sum = |rank| checksum(rank, contents);
            Sums {
                crc64nvme: sum(CRC64NVME)[..].try_into().expect("it has 64 bits"),
                crc32c: sum(CRC32C)[..].try_into().expect("it has 32 bits"),
                crc32: sum(CRC32)[..].try_into().expect("it has 32 bits"),
                md5: md5.next(),
            }
        });
        sums.collect()
    }

    /// Answers show by their checksums what they are about, so one without does not.
    fn goes_by_sums(&self) {
        if self.may_repeat && matches!(self.by.load(Relaxed), 0 | NOTHING) {
            self.by.store(SUM, Relaxed);
        }
    }

    /// Compare an answer that has a checksum with these `contents`.
    pub fn compare(&self, head: &[u8], contents: &[u8]) -> Receipt {
        if are_intact(head, contents) {
            self.goes_by_sums();
            return Receipt::Fits;
        }
        let by = told(head).map_or("", |(rank, _)| CHECKSUMS[rank].0);
        confirmed_other_contents(by);
        Receipt::OtherContents
    }

    /// Compare an answer with the upload that it seems to be for.
    pub fn look_at(&self, head: &[u8], sums: &Sums) -> Receipt {
        let (told, by) = (told(head), self.by.load(Relaxed));
        let ours = told.as_ref().and_then(|(rank, _)| sums.of(*rank));
        if let (Some((rank, theirs)), Some(ours)) = (&told, ours) {
            if ours != theirs {
                confirmed_other_contents(CHECKSUMS[*rank].0);
                return Receipt::OtherContents;
            }
            self.goes_by_sums();
            return Receipt::Fits;
        }
        if told.is_some() {
            return Receipt::AnotherSum;
        }
        if by == SUM {
            return Receipt::Unclear;
        }
        let etag = || {
            let (_, value) = headers(head).find(|(name, _)| name.eq_ignore_ascii_case(b"etag"))?;
            hash(value)
        };
        let same = sums.md5.and_then(|ours| Some(etag()? == ours));
        // Somebody else can have found out meanwhile.
        let learn = |by| {
            let _ = self.by.compare_exchange(0, by, Relaxed, Relaxed);
        };
        match (by, same) {
            (_, Some(true)) => {
                learn(ETAG);
                Receipt::Fits
            }
            (ETAG, Some(false)) => {
                confirmed_other_contents("etag");
                Receipt::OtherEtag
            }
            (ETAG, None) => Receipt::Unclear,
            // If the service encrypts, its ETags can be hashes of something else. Then all are.
            _ => {
                if by == 0 && self.without.fetch_add(1, Relaxed) + 1 == SOME {
                    learn(NOTHING);
                }
                Receipt::Silent
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn notices_contents_with_another_checksum() {
        let text = b"syq";
        let encode = |bytes: &[u8]| base64::engine::general_purpose::STANDARD.encode(bytes);
        for (name, algorithm) in CHECKSUMS {
            let mut checksum = algorithm.into_impl();
            checksum.update(text);
            let value = encode(&checksum.finalize());
            let head =
                |value: &str| format!("HTTP/1.1 200 OK\r\nETag: \"a\"\r\n{name}: {value}\r\n\r\n");
            assert!(are_intact(head(&value).as_bytes(), text), "{name}");
            assert!(!are_intact(head(&value).as_bytes(), b"SYQ"), "{name}");
            // That of a large object's parts, and something that is none.
            let of_parts = format!("{value}-3");
            assert!(are_intact(head(&of_parts).as_bytes(), b"SYQ"), "{name}");
            assert!(are_intact(head("?").as_bytes(), b"SYQ"), "{name}");
        }
        assert!(are_intact(b"HTTP/1.1 200 OK\r\n\r\n", text));
        // Google has two in one header, or one in each of two. It calls them by other names.
        let mut google = Crc32c.into_impl();
        google.update(text);
        let google = encode(&google.finalize());
        for sums in [
            format!("X-Goog-Hash: crc32c={google},md5=AAAA"),
            format!("x-goog-hash: md5=AAAA, crc32c={google}"),
            format!("x-goog-hash: md5=AAAA\r\nx-goog-hash: crc32c={google}"),
        ] {
            let head = format!("HTTP/1.1 200 OK\r\n{sums}\r\n\r\n");
            assert!(are_intact(head.as_bytes(), text), "{sums}");
            assert!(!are_intact(head.as_bytes(), b"SYQ"), "{sums}");
        }
        assert!(are_intact(
            b"HTTP/1.1 200 OK\r\nx-goog-hash: md5=AAAA\r\n\r\n",
            text
        ));
        // The one that the SDK prefers decides.
        let mut best = Crc64Nvme.into_impl();
        best.update(text);
        let best = encode(&best.finalize());
        let wrong = encode(&[0; 32]);
        let head = format!(
            "HTTP/1.1 200 OK\r\nx-amz-checksum-sha256: {wrong}\r\nX-Amz-Checksum-Crc64nvme: {best}\r\n\r\n"
        );
        assert!(are_intact(head.as_bytes(), text));
    }

    fn answer(header: &str) -> Vec<u8> {
        format!("HTTP/1.1 200 OK\r\n{header}\r\nContent-Length: 0\r\n\r\n").into()
    }

    /// If a service sends one answer twice, the next ones would all seem to be for other files.
    #[test]
    fn an_answer_about_another_file_does_not_fit() {
        let engine = base64::engine::general_purpose::STANDARD;
        let base64 = |rank, text: &[u8]| engine.encode(checksum(rank, text));
        let hex = |text: &[u8]| {
            let digits = hashes(&[text])[0].map(|byte| format!("{byte:02x}"));
            digits.concat()
        };
        let crc32c = |text: &[u8]| format!("x-amz-checksum-crc32c: {}", base64(CRC32C, text));
        let crc32 = |text: &[u8]| format!("x-amz-checksum-crc32: {}", base64(CRC32, text));
        let files: Vec<Vec<u8>> = (0..70).map(|n| format!("file {n}").into()).collect();
        let files: Vec<&[u8]> = files.iter().map(|file| &file[..]).collect();
        type Says<'a> = &'a dyn Fn(&[u8]) -> String;
        let services: [(Receipt, Says); 6] = [
            (Receipt::OtherContents, &|text| {
                // AWS, here with a key of the customer.
                let other = hex(&[text, b"encrypted"].concat());
                let sum = base64(CRC64NVME, text);
                format!("ETag: \"{other}\"\r\nx-amz-checksum-crc64nvme: {sum}")
            }),
            (Receipt::OtherContents, &crc32c),
            (Receipt::OtherContents, &crc32),
            (Receipt::OtherContents, &|text| {
                format!("x-goog-hash: crc32c={}", base64(CRC32C, text))
            }),
            (Receipt::OtherEtag, &|text| {
                format!("ETag: \"{}\"", hex(text))
            }),
            (Receipt::OtherEtag, &|text| {
                format!("etag: {}", hex(text).to_uppercase())
            }),
        ];
        for (other, says) in services {
            let receipts = Receipts::new(true);
            let sums = receipts.sums(&files);
            assert_eq!(sums.len(), files.len());
            let look = |file: &[u8], sums| receipts.look_at(&answer(&says(file)), sums);
            for (file, sums) in files.iter().zip(&sums) {
                assert_eq!(look(file, sums), Receipt::Fits);
            }
            for (file, sums) in files.iter().zip(&sums[1..]) {
                assert_eq!(look(file, sums), other);
            }
            // One that says nothing of it could be about anything, and changes nothing.
            for sums in &sums {
                for header in [
                    "Server: some",
                    "ETag: \"a-1\"",
                    "x-amz-checksum-type: FULL_OBJECT",
                ] {
                    let found = receipts.look_at(&answer(header), sums);
                    assert_eq!(found, Receipt::Unclear, "{header}");
                }
            }
            let sums = receipts.sums(&files[..1])[0];
            assert_eq!(sums.md5.is_some(), other == Receipt::OtherEtag);
            assert_eq!(look(files[1], &sums), other);
            // A service can have several kinds of machines.
            let wrong = answer(&crc32c(files[1]));
            assert_eq!(receipts.look_at(&wrong, &sums), Receipt::OtherContents);
            // Others take a look at the contents.
            for (rank, known) in [(0, true), (1, true), (2, true), (3, false), (4, false)] {
                let sum = |text| format!("{}: {}", CHECKSUMS[rank].0, base64(rank, text));
                let sums = receipts.sums(&files[..1])[0];
                for (of, expected) in [
                    (files[0], Receipt::Fits),
                    (files[1], Receipt::OtherContents),
                ] {
                    let head = answer(&sum(of));
                    let found = receipts.look_at(&head, &sums);
                    assert_eq!(found, if known { expected } else { Receipt::AnotherSum });
                    assert_eq!(receipts.compare(&head, files[0]), expected);
                }
            }
            // If nothing may be sent again, only a checksum is reason enough.
            let receipts = Receipts::new(false);
            let by_etag = other == Receipt::OtherEtag;
            for (file, sums) in files.iter().zip(receipts.sums(&files)) {
                let expected = if by_etag {
                    Receipt::Silent
                } else {
                    Receipt::Fits
                };
                assert_eq!(receipts.look_at(&answer(&says(file)), &sums), expected);
            }
            let sums = receipts.sums(&files[..1])[0];
            let found = receipts.look_at(&answer(&says(files[1])), &sums);
            let expected = if by_etag { Receipt::Silent } else { other };
            assert_eq!((sums.md5, found), (None, expected));
            let found = receipts.look_at(&answer("Server: some"), &sums);
            assert_eq!(found, Receipt::Silent);
        }
    }

    #[test]
    fn a_service_with_other_etags_gets_by_without_hashes() {
        for header in [
            "ETag: \"0123456789abcdef0123456789abcdef\"",
            "ETag: \"a-1\"",
            "a: b",
        ] {
            let receipts = Receipts::new(true);
            for _ in 0..SOME {
                let sums = receipts.sums(&[b"file"])[0];
                assert!(sums.md5.is_some());
                let found = receipts.look_at(&answer(header), &sums);
                assert_eq!(found, Receipt::Silent, "{header}");
            }
            let sums = receipts.sums(&[b"file"])[0];
            assert!(sums.md5.is_none(), "{header}");
            // Should one come with a checksum after all, the next ones are not believed without.
            assert_eq!(receipts.look_at(&answer(header), &sums), Receipt::Silent);
            let sum = base64::engine::general_purpose::STANDARD.encode(sums.crc32);
            let good = answer(&format!("x-amz-checksum-crc32: {sum}"));
            assert_eq!(receipts.look_at(&good, &sums), Receipt::Fits);
            assert_eq!(receipts.look_at(&answer(header), &sums), Receipt::Unclear);
        }
    }
}
